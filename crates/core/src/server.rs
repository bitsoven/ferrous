//! DNS serving: a TCP/UDP listener pair that forwards every query upstream.
//!
//! Phase 0 has no filtering yet; this exists to measure the forwarding path
//! against Pi-hole and AdGuard Home.

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use hickory_server::Server;
use hickory_server::net::runtime::Time;
use hickory_server::proto::op::{
    Header, HeaderCounts, Message, MessageType, Metadata, ResponseCode,
};
use hickory_server::proto::rr::Record;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::{error, info, warn};

use crate::config::Config;
use crate::error::{Error, Result};
use crate::upstream;

/// Idle TCP connections are dropped after this long, per hickory's listener
/// contract. Without it a half-open client holds a task forever.
const TCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-connection write buffer for TCP answers.
const RESPONSE_BUFFER_SIZE: usize = 4096;

/// Runs until `shutdown` resolves. Shutdown is passed in rather than read from
/// signal handling so the same entry point serves both the binary and tests.
pub async fn serve<F>(config: Config, shutdown: F) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let forwarder = Forwarder {
        upstreams: config.upstream.clone(),
    };
    let mut server = Server::new(forwarder);

    for addr in &config.listen {
        let (udp, tcp) = bind(*addr).await?;
        server.register_socket(udp);
        server.register_listener(tcp, TCP_REQUEST_TIMEOUT, RESPONSE_BUFFER_SIZE);
        info!(%addr, "listening for DNS");
    }

    let token = server.shutdown_token().clone();
    tokio::select! {
        result = server.block_until_done() => result.map_err(Error::from)?,
        () = shutdown => {
            info!("shutting down");
            token.cancel();
        }
    }

    Ok(())
}

async fn bind(addr: SocketAddr) -> Result<(tokio::net::UdpSocket, tokio::net::TcpListener)> {
    bind_pair(addr)
        .await
        .map_err(|source| Error::Bind { addr, source })
}

async fn bind_pair(
    addr: SocketAddr,
) -> std::io::Result<(tokio::net::UdpSocket, tokio::net::TcpListener)> {
    let udp = tokio::net::UdpSocket::bind(addr).await?;
    // Bind TCP to the address the OS actually assigned, so `:0` yields one port
    // for both protocols instead of two unrelated ephemeral ports.
    let tcp = tokio::net::TcpListener::bind(udp.local_addr()?).await?;
    Ok((udp, tcp))
}

struct Forwarder {
    upstreams: Vec<SocketAddr>,
}

impl Forwarder {
    /// Asks each upstream in order; the first answer wins.
    async fn resolve(&self, request: &Request) -> Result<Message> {
        let query = request.as_slice();
        let mut last_error = None;

        for upstream_addr in &self.upstreams {
            match upstream::exchange(*upstream_addr, query).await {
                Ok(message) => return Ok(message),
                Err(err) => {
                    warn!(upstream = %upstream_addr, error = %err, "upstream attempt failed");
                    last_error = Some(err);
                }
            }
        }

        // Config validation rejects an empty upstream list, so this is only
        // reachable if every upstream failed.
        Err(last_error.unwrap_or(Error::Config("`upstream` must not be empty")))
    }
}

#[async_trait]
impl RequestHandler for Forwarder {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let message = match self.resolve(request).await {
            Ok(message) => message,
            Err(err) => {
                warn!(src = %request.src(), error = %err, "forwarding failed, answering servfail");
                return reply(request, ResponseCode::ServFail, &mut response_handle).await;
            }
        };

        let Message {
            mut metadata,
            answers,
            authorities,
            additionals,
            edns,
            ..
        } = message;

        // What we relay is a response, whatever the upstream put in its header.
        metadata.message_type = MessageType::Response;

        // Relay the upstream's EDNS (extended DNS errors, cookies, ...) but never
        // advertise a payload larger than the client asked for.
        let mut edns = edns.or_else(|| request.edns.clone());
        if let (Some(edns), Some(client_edns)) = (edns.as_mut(), request.edns.as_ref()) {
            edns.set_max_payload(client_edns.max_payload());
        }

        let response = MessageResponseBuilder::new(&request.queries, edns.as_ref()).build(
            metadata,
            &answers,
            &authorities,
            &[] as &[Record],
            &additionals,
        );

        match response_handle.send_response(response).await {
            Ok(info) => info,
            Err(err) => {
                error!(error = %err, "failed to send response");
                serv_failed(request)
            }
        }
    }
}

async fn reply<R: ResponseHandler>(
    request: &Request,
    code: ResponseCode,
    response_handle: &mut R,
) -> ResponseInfo {
    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
        .error_msg(&request.metadata, code);

    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(err) => {
            error!(error = %err, "failed to send error response");
            serv_failed(request)
        }
    }
}

/// A header-only SERVFAIL, used when the response channel itself is broken and
/// there is nobody left to answer.
fn serv_failed(request: &Request) -> ResponseInfo {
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
