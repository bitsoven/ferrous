//! Query metadata and log-record fields shared by the request handler and
//! `answer`/`forward` in `server.rs`.

use std::time::{SystemTime, UNIX_EPOCH};

use hickory_server::proto::rr::{DNSClass, RecordType};
use hickory_server::server::Request;

use crate::cache::Key;

/// What the query log records about a decision.
#[derive(Debug, Default)]
pub(super) struct LogFields {
    pub(super) blocked: bool,
    pub(super) category: Option<String>,
    pub(super) reason: Option<String>,
}

impl LogFields {
    pub(super) fn blocked(reason: String, category: Option<String>) -> Self {
        Self {
            blocked: true,
            category,
            reason: Some(reason),
        }
    }

    pub(super) fn rewritten(reason: &'static str) -> Self {
        Self {
            blocked: false,
            category: None,
            reason: Some(reason.to_string()),
        }
    }
}

/// One question's cache key and identity, when the request has exactly one IN
/// question. Anything else skips cache, filtering by name and logging.
pub(super) struct QueryMeta {
    pub(super) name: String,
    pub(super) qtype: RecordType,
    pub(super) key: Key,
}

pub(super) fn query_meta(request: &Request) -> Option<QueryMeta> {
    let queries = request.queries.queries();
    if queries.len() != 1 {
        return None;
    }
    let query = &queries[0];
    if query.query_class() != DNSClass::IN {
        return None;
    }

    let name = query
        .name()
        .to_string()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let qtype = query.query_type();
    let dnssec_ok = request
        .edns
        .as_ref()
        .is_some_and(|edns| edns.flags().dnssec_ok);
    let key = Key::from_request_parts(
        &name,
        u16::from(qtype),
        dnssec_ok,
        request.metadata.checking_disabled,
    );

    Some(QueryMeta { name, qtype, key })
}

pub(super) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}
