//! DNS-over-HTTPS upstream exchange (RFC 8484 POST).
//!
//! The HTTP client (timeout, trust roots, HTTP/2) is built once by the caller;
//! this module only encodes one request/response round trip.

use hickory_proto::op::Message;
use reqwest::Client;

use crate::error::{Error, Result};
use crate::upstream::{ExpectedQuery, decode_expected};

const DNS_MESSAGE: &str = "application/dns-message";

/// One DoH exchange: POST the raw DNS query and decode the raw DNS answer.
pub(crate) async fn exchange(
    client: &Client,
    url: &str,
    query: &[u8],
    expected: &ExpectedQuery,
) -> Result<Message> {
    let response = client
        .post(url)
        .header("content-type", DNS_MESSAGE)
        .header("accept", DNS_MESSAGE)
        .body(query.to_vec())
        .send()
        .await
        .map_err(|err| Error::Tls(format!("{url}: {err}")))?;

    let status = response.status();
    if !status.is_success() {
        return Err(Error::Tls(format!("{url}: HTTP {status}")));
    }

    let body = response
        .bytes()
        .await
        .map_err(|err| Error::Tls(format!("{url}: {err}")))?;

    // UpstreamBadReply needs a SocketAddr, which a DoH URL does not provide.
    decode_expected(&body, expected).map_err(|reason| Error::Tls(format!("{url}: {reason}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use hickory_proto::op::{
        Header, HeaderCounts, MessageType, Metadata, OpCode, Query, ResponseCode,
    };
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use hickory_server::Server;
    use hickory_server::net::runtime::Time;
    use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
    use hickory_server::zone_handler::MessageResponseBuilder;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::server::ResolvesServerCert;
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const ANSWER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

    struct AnswerA {
        wrong_id: bool,
    }

    #[async_trait]
    impl RequestHandler for AnswerA {
        async fn handle_request<R: ResponseHandler, T: Time>(
            &self,
            request: &Request,
            mut response_handle: R,
        ) -> ResponseInfo {
            let mut metadata = Metadata::response_from_request(&request.metadata);
            if self.wrong_id {
                metadata.id = request.metadata.id.wrapping_add(1);
            }
            metadata.recursion_available = true;
            metadata.response_code = ResponseCode::NoError;

            let answers: Vec<Record> = request
                .queries
                .queries()
                .iter()
                .filter(|query| query.query_type() == RecordType::A)
                .map(|query| {
                    Record::from_rdata(query.original().name().clone(), 60, RData::A(A(ANSWER)))
                })
                .collect();
            let empty: &[Record] = &[];
            let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
                .build(metadata, &answers, empty, empty, empty);

            match response_handle.send_response(response).await {
                Ok(info) => info,
                Err(_) => {
                    let mut metadata = Metadata::new(
                        request.metadata.id,
                        MessageType::Response,
                        request.metadata.op_code,
                    );
                    metadata.response_code = ResponseCode::ServFail;
                    ResponseInfo::from(Header {
                        metadata,
                        counts: HeaderCounts::default(),
                    })
                }
            }
        }
    }

    struct DohServer {
        base: String,
        client: Client,
    }

    async fn start_doh() -> DohServer {
        start_doh_with(false).await
    }

    async fn start_doh_wrong_id() -> DohServer {
        start_doh_with(true).await
    }

    async fn start_doh_with(wrong_id: bool) -> DohServer {
        let generated = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .expect("generate cert");
        let cert_pem = generated.cert.pem().into_bytes();

        let provider = hickory_server::net::tls::default_provider();
        let key =
            PrivateKeyDer::try_from(generated.signing_key.serialize_der()).expect("private key");
        let certified = CertifiedKey::from_der(vec![generated.cert.der().clone()], key, &provider)
            .expect("certified key");
        let resolver: Arc<dyn ResolvesServerCert> = Arc::new(SingleCertAndKey::from(certified));

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let mut server = Server::new(AnswerA { wrong_id });
        server
            .register_https_listener(
                listener,
                Duration::from_secs(5),
                resolver,
                None,
                "/dns-query".to_string(),
            )
            .expect("register https listener");
        tokio::spawn(async move {
            let _ = server.block_until_done().await;
        });

        let certificate = reqwest::Certificate::from_pem(&cert_pem).expect("reqwest cert");
        let client = Client::builder()
            .add_root_certificate(certificate)
            .http2_prior_knowledge()
            .build()
            .expect("doh client");

        DohServer {
            base: format!("https://localhost:{}", addr.port()),
            client,
        }
    }

    fn query_bytes(id: u16) -> Vec<u8> {
        let mut message = Message::new(id, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(
            "example.com.".parse().expect("valid name"),
            RecordType::A,
        ));
        message.to_vec().expect("query encodes")
    }

    fn expected(query: &[u8]) -> ExpectedQuery {
        ExpectedQuery::from_message(&Message::from_vec(query).expect("query decodes"))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn posts_query_over_https_h2_and_decodes_answer() {
        let doh = start_doh().await;
        let url = format!("{}/dns-query", doh.base);
        let query = query_bytes(0x4321);
        let message = exchange(&doh.client, &url, &query, &expected(&query))
            .await
            .expect("exchange");

        assert_eq!(message.metadata.id, 0x4321);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(&message.answers[0].data, &RData::A(A(ANSWER)));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrong_path_returns_error() {
        let doh = start_doh().await;
        let url = format!("{}/wrong-path", doh.base);
        let query = query_bytes(0x1234);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            exchange(&doh.client, &url, &query, &expected(&query)),
        )
        .await
        .expect("does not hang");

        let err = result.expect_err("wrong path must fail");
        assert!(
            matches!(&err, Error::Tls(message) if message.starts_with(&url)),
            "unexpected error: {err}"
        );
    }

    /// Minimal cleartext HTTP/2 server answering stream 1 with static-table
    /// `:status` `status_byte` (0x88 = 200, 0x8e = 500).
    async fn spawn_h2c_status(status_byte: u8) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut preface = [0u8; 24];
            if stream.read_exact(&mut preface).await.is_err() {
                return;
            }
            // Empty server SETTINGS frame.
            let _ = stream.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await;

            loop {
                let mut header = [0u8; 9];
                if stream.read_exact(&mut header).await.is_err() {
                    return;
                }
                let len = (usize::from(header[0]) << 16)
                    | (usize::from(header[1]) << 8)
                    | usize::from(header[2]);
                let (kind, flags) = (header[3], header[4]);
                let stream_id =
                    u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
                let mut payload = vec![0u8; len];
                if stream.read_exact(&mut payload).await.is_err() {
                    return;
                }
                if kind == 4 && flags & 1 == 0 {
                    // ACK the client's SETTINGS.
                    let _ = stream.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
                }
                if stream_id == 1 && flags & 1 != 0 {
                    // HEADERS with END_HEADERS|END_STREAM and the static status.
                    let _ = stream
                        .write_all(&[0, 0, 1, 1, 5, 0, 0, 0, 1, status_byte])
                        .await;
                    let _ = stream.flush().await;
                    return;
                }
            }
        });
        addr
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wrong_id_returns_error() {
        let doh = start_doh_wrong_id().await;
        let url = format!("{}/dns-query", doh.base);
        let query = query_bytes(0x4321);
        let err = exchange(&doh.client, &url, &query, &expected(&query))
            .await
            .expect_err("wrong id must fail");
        assert!(
            matches!(&err, Error::Tls(message) if message.contains("response id does not match query")),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn non_success_status_returns_error() {
        let addr = spawn_h2c_status(0x8e).await;
        let client = Client::builder()
            .http2_prior_knowledge()
            .build()
            .expect("client");
        let url = format!("http://{addr}/dns-query");
        let query = query_bytes(0x1234);
        let err = exchange(&client, &url, &query, &expected(&query))
            .await
            .expect_err("500 must fail");
        assert!(
            matches!(&err, Error::Tls(message) if message.contains("HTTP 500")),
            "unexpected error: {err}"
        );
    }
}
