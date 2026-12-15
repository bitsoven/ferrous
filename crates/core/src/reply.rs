//! Response construction: relayed answers, synthesized blocks and errors.
//!
//! Split out of `server.rs` to keep both files small; these are the only places
//! that build a `MessageResponse`, so header/EDNS handling stays in one file.

use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_server::proto::op::{
    Header, HeaderCounts, LowerQuery, Message, MessageType, Metadata, ResponseCode,
};
use hickory_server::proto::rr::rdata::{A, AAAA};
use hickory_server::proto::rr::{RData, Record, RecordType};
use hickory_server::server::{Request, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tracing::error;

use crate::blocking::{BlockingMode, BlockingSettings};

const BLOCKED_TTL: u32 = 2;

pub(crate) async fn send_relayed<R: ResponseHandler>(
    request: &Request,
    message: Message,
    response_handle: &mut R,
) -> ResponseInfo {
    let Message {
        mut metadata,
        answers,
        authorities,
        additionals,
        ..
    } = message;

    // What we relay is a response, whatever the upstream put in its header.
    metadata.message_type = MessageType::Response;

    // Build the reply OPT from the client's request only. Upstream options
    // (cookies, ECS, EDE, NSID, ...) are scoped to the upstream hop and must
    // never be replayed to a client; max payload and the DO bit stay the
    // client's.
    let mut edns = request.edns.clone();
    if let Some(edns) = edns.as_mut() {
        edns.options_mut().options.clear();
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

/// Answers a blocked query according to the configured [`BlockingSettings`]:
/// NULL addresses (the default), NXDOMAIN, REFUSED, or caller-supplied
/// addresses. Every blocked path (lists, services, rules, quotas) uses this one
/// helper so the mode cannot drift between them.
pub(crate) async fn send_blocked<R: ResponseHandler>(
    request: &Request,
    settings: &BlockingSettings,
    response_handle: &mut R,
) -> ResponseInfo {
    let Some(query) = request.queries.queries().first() else {
        return serv_failed(request);
    };
    let (code, answers) = match settings.mode {
        BlockingMode::Default => (
            ResponseCode::NoError,
            block_answers(
                query,
                Some(Ipv4Addr::UNSPECIFIED),
                Some(Ipv6Addr::UNSPECIFIED),
            ),
        ),
        BlockingMode::NxDomain => (ResponseCode::NXDomain, Vec::new()),
        BlockingMode::Refused => (ResponseCode::Refused, Vec::new()),
        BlockingMode::Custom => (
            ResponseCode::NoError,
            block_answers(query, settings.ipv4, settings.ipv6),
        ),
    };

    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.recursion_available = true;
    metadata.authoritative = true;
    metadata.response_code = code;

    let empty: &[Record] = &[];
    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
        .build(metadata, &answers, empty, empty, empty);

    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(err) => {
            error!(error = %err, "failed to send blocked response");
            serv_failed(request)
        }
    }
}

fn block_answers(
    query: &LowerQuery,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
) -> Vec<Record> {
    let name = query.original().name().clone();
    match query.query_type() {
        RecordType::A => ipv4
            .map(|ip| Record::from_rdata(name.clone(), BLOCKED_TTL, RData::A(A(ip))))
            .into_iter()
            .collect(),
        RecordType::AAAA => ipv6
            .map(|ip| Record::from_rdata(name.clone(), BLOCKED_TTL, RData::AAAA(AAAA(ip))))
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

/// Empty NOERROR (NODATA) answer used for AAAA when IPv6 is disabled.
pub(crate) async fn send_nodata<R: ResponseHandler>(
    request: &Request,
    response_handle: &mut R,
) -> ResponseInfo {
    let mut metadata = Metadata::response_from_request(&request.metadata);
    metadata.recursion_available = true;
    metadata.response_code = ResponseCode::NoError;

    let empty: &[Record] = &[];
    let response = MessageResponseBuilder::new(&request.queries, request.edns.as_ref())
        .build(metadata, empty, empty, empty, empty);

    match response_handle.send_response(response).await {
        Ok(info) => info,
        Err(err) => {
            error!(error = %err, "failed to send nodata response");
            serv_failed(request)
        }
    }
}

pub(crate) async fn reply<R: ResponseHandler>(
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
pub(crate) fn serv_failed(request: &Request) -> ResponseInfo {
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
