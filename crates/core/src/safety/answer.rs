//! DNS answer synthesis for rewrites and Safe Search.
//!
//! Kept in its own module so `server.rs` only needs one early hook in
//! `Forwarder::answer`. Answers bypass the cache and are never cached.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use hickory_server::net::xfer::Protocol;
use hickory_server::proto::op::{Message, MessageType, Metadata, OpCode, Query, ResponseCode};
use hickory_server::proto::rr::rdata::{A, AAAA, CNAME};
use hickory_server::proto::rr::{Name, RData, Record, RecordType};
use hickory_server::server::{Request, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::{error, warn};

use super::Plan;
use super::rewrites::REWRITE_TTL;
use crate::dns_settings::runtime::{self, RuntimeDns};
use crate::reply::serv_failed;
use crate::server::Forwarder;
use crate::server::query::LogFields;

impl Forwarder {
    /// Applies an explicit rewrite or Safe Search before filtering and cache.
    /// Returns `None` when the query should follow the normal path.
    pub(crate) async fn apply_safety<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: &mut R,
        name: &str,
        qtype: RecordType,
    ) -> Option<(ResponseInfo, LogFields)> {
        let decision = self.safety.decide(name, qtype)?;
        let settings = runtime::current(&self.dns);
        match &decision.plan {
            Plan::Address { ip } => {
                if settings.rebinding_blocks_ip(name, *ip) {
                    return Some(self.refuse_rebinding(request, response_handle).await);
                }
                let info = send_address(request, response_handle, *ip).await;
                Some((info, LogFields::rewritten(decision.reason)))
            }
            Plan::Alias { target } => {
                match self
                    .send_alias(request, response_handle, target, qtype, &settings)
                    .await
                {
                    Ok(info) => Some((info, LogFields::rewritten(decision.reason))),
                    Err(()) => Some(self.refuse_rebinding(request, response_handle).await),
                }
            }
        }
    }

    async fn send_alias<R: ResponseHandler>(
        &self,
        request: &Request,
        response_handle: &mut R,
        target: &str,
        qtype: RecordType,
        settings: &RuntimeDns,
    ) -> std::result::Result<ResponseInfo, ()> {
        let Some(query) = request.queries.queries().first() else {
            return Ok(serv_failed(request));
        };
        let Some(target_name) = Name::from_str(&format!("{target}.")).ok() else {
            warn!(target, "rewrite target is not a valid DNS name");
            return Ok(serv_failed(request));
        };
        let original = query.original().name().clone();
        let mut answers = vec![Record::from_rdata(
            original,
            REWRITE_TTL,
            RData::CNAME(CNAME(target_name)),
        )];

        // A/AAAA queries carry the target's addresses too when upstream has
        // them; a failed lookup still answers with the CNAME.
        if matches!(qtype, RecordType::A | RecordType::AAAA)
            && let Some(synthetic) = synthetic_request(target, qtype)
        {
            match self.resolve_alias(&synthetic).await {
                Ok(message) => {
                    let target_key = target.trim_end_matches('.').to_ascii_lowercase();
                    if settings.rebinding_blocks(&target_key, &message) {
                        return Err(());
                    }
                    answers.extend(
                        message
                            .answers
                            .into_iter()
                            .filter(|record| record.record_type() == qtype),
                    );
                }
                Err(err) => {
                    warn!(target, error = %err, "rewrite target resolution failed; answering cname only");
                }
            }
        }

        Ok(send_response(request, response_handle, answers).await)
    }
}

/// Builds a recursive query for an alias target and resolves it upstream.
fn synthetic_request(target: &str, qtype: RecordType) -> Option<Request> {
    let mut message = Message::new(0, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    let name = Name::from_str(&format!("{target}.")).ok()?;
    message.add_query(Query::query(name, qtype));
    let bytes = message.to_vec().ok()?;
    Request::from_bytes(bytes, SocketAddr::from(([127, 0, 0, 1], 0)), Protocol::Udp).ok()
}

async fn send_address<R: ResponseHandler>(
    request: &Request,
    response_handle: &mut R,
    ip: IpAddr,
) -> ResponseInfo {
    let Some(query) = request.queries.queries().first() else {
        return serv_failed(request);
    };
    let rdata = match ip {
        IpAddr::V4(v4) => RData::A(A(v4)),
        IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
    };
    let answer = Record::from_rdata(query.original().name().clone(), REWRITE_TTL, rdata);
    send_response(request, response_handle, vec![answer]).await
}

async fn send_response<R: ResponseHandler>(
    request: &Request,
    response_handle: &mut R,
    answers: Vec<Record>,
) -> ResponseInfo {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.recursion_available = true;
    metadata.authoritative = true;
    metadata.response_code = ResponseCode::NoError;

    let empty: &[Record] = &[];
    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
        .build(metadata, &answers, empty, empty, empty);
    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(err) => {
            error!(error = %err, "failed to send rewrite response");
            serv_failed(request)
        }
    }
}
