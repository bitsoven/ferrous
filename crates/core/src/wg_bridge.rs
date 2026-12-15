//! Bridge between hickory's request handling and the WireGuard DNS endpoint:
//! the same `Forwarder` answers tunnel queries, and responses are captured as
//! wire bytes instead of written to a socket.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hickory_server::net::NetError;
use hickory_server::net::runtime::{Time, TokioTime};
use hickory_server::net::xfer::Protocol;
use hickory_server::proto::rr::Record;
use hickory_server::proto::serialize::binary::BinEncoder;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponse;

use crate::server::Forwarder;

/// `RequestHandler` adapter so the same forwarding logic can be shared by the
/// hickory listeners and the WireGuard DNS endpoint.
#[derive(Clone)]
pub(crate) struct SharedForwarder(pub(crate) Arc<Forwarder>);

#[async_trait]
impl RequestHandler for SharedForwarder {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        response_handle: R,
    ) -> ResponseInfo {
        self.0
            .handle_request::<R, T>(request, response_handle)
            .await
    }
}

/// Captures a generated response as wire bytes instead of writing it to a
/// socket; used by the WireGuard endpoint.
#[derive(Clone, Default)]
pub(crate) struct CaptureHandler {
    bytes: Arc<Mutex<Option<Vec<u8>>>>,
}

#[async_trait]
impl ResponseHandler for CaptureHandler {
    async fn send_response<'a>(
        &mut self,
        response: MessageResponse<
            '_,
            'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
            impl Iterator<Item = &'a Record> + Send + 'a,
        >,
    ) -> Result<ResponseInfo, NetError> {
        let mut bytes = Vec::with_capacity(512);
        let info = {
            let mut encoder = BinEncoder::new(&mut bytes);
            response.destructive_emit(&mut encoder)?
        };
        *self
            .bytes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(bytes);
        Ok(info)
    }
}

#[async_trait]
impl crate::wg::DnsResolver for Forwarder {
    async fn resolve(&self, query: &[u8], client: std::net::Ipv4Addr) -> Option<Vec<u8>> {
        let src = SocketAddr::new(std::net::IpAddr::V4(client), 0);
        let request = Request::from_bytes(query.to_vec(), src, Protocol::Udp).ok()?;
        let capture = CaptureHandler::default();
        self.handle_request::<CaptureHandler, TokioTime>(&request, capture.clone())
            .await;
        capture
            .bytes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}
